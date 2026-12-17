use super::*;

pub(super) fn consent_to_config(rec: edda::plugin_host::ConsentRecord) -> ConsentedPluginRecord {
    ConsentedPluginRecord {
        capability_fingerprint: rec.capability_fingerprint,
        granted_capabilities: rec.granted_capabilities,
        granted_events: rec.granted_events,
        granted_policies: rec.granted_policies,
        granted_execution_hooks: rec.granted_execution_hooks,
        entrypoint_sha256: rec.entrypoint_sha256,
        entrypoint_path: rec.entrypoint_path,
    }
}

pub(super) fn apply_plugin_setting_value(
    app: &mut EddaApp,
    plugin_id: &str,
    key: &str,
    val: serde_json::Value,
    cx: &mut Context<EddaApp>,
) {
    let pid = plugin_id.to_owned();
    let k = key.to_owned();
    crate::ui::settings::security::gate_policy_mutation(
        app,
        &format!("plugins.plugin_settings.{pid}.{k}"),
        format!("plugin_setting={pid}.{k}"),
        cx,
        move |this, cx| {
            this.config
                .plugins
                .plugin_settings
                .entry(pid)
                .or_default()
                .insert(k, val);
            let host_cfg = crate::plugins::build_plugin_host_config(&this.config);
            cx.background_executor()
                .spawn(async move {
                    edda::plugin_host::global_plugin_host().reload(host_cfg);
                })
                .detach();
        },
    );
}

pub(super) fn apply_plugin_text_setting(
    app: &mut EddaApp,
    plugin_id: &str,
    key: &str,
    raw: &str,
    cx: &mut Context<EddaApp>,
) {
    let is_int = edda::plugin_host::global_plugin_host()
        .plugin_snapshot(plugin_id)
        .and_then(|p| p.manifest)
        .and_then(|m| m.contributions.settings.into_iter().find(|s| s.key == key))
        .is_some_and(|s| s.kind == edda::plugin_host::SettingKind::Int);
    if is_int {
        match raw.trim().parse::<i64>() {
            Ok(num) => {
                apply_plugin_setting_value(app, plugin_id, key, serde_json::json!(num), cx);
            }
            Err(_) => {
                let msg = if app.language() == Language::En {
                    format!("Setting '{key}' must be an integer")
                } else {
                    format!("El ajuste '{key}' debe ser un número entero")
                };
                if let Some(st) = app.settings_overlay.as_mut() {
                    st.plugins_ui.status_banner = Some((msg.clone(), true));
                }
                app.show_toast(msg, cx);
                cx.notify();
            }
        }
    } else {
        apply_plugin_setting_value(app, plugin_id, key, serde_json::json!(raw), cx);
    }
}

pub(super) fn run_local_plugin_op(app: &mut EddaApp, is_update: bool, cx: &mut Context<EddaApp>) {
    let raw_path = app
        .settings_overlay
        .as_ref()
        .map(|s| s.plugins_ui.path_input.text.trim().to_owned())
        .unwrap_or_default();
    let en = app.language() == Language::En;
    if raw_path.is_empty() {
        let msg = if en {
            "Enter a local plugin directory path first".to_owned()
        } else {
            "Introduce primero la ruta de un directorio de plugin local".to_owned()
        };
        if let Some(st) = app.settings_overlay.as_mut() {
            st.plugins_ui.status_banner = Some((msg, true));
        }
        cx.notify();
        return;
    }
    let Some(target_dir) = crate::plugins::plugins_dir() else {
        return;
    };
    if let Some(st) = app.settings_overlay.as_mut() {
        st.plugins_ui.op_in_flight = true;
        st.plugins_ui.status_banner = None;
    }
    let source = PathBuf::from(raw_path);
    let host_cfg = crate::plugins::build_plugin_host_config(&app.config);
    cx.spawn(async move |this, cx| {
        let outcome = cx
            .background_executor()
            .spawn(async move {
                let res = if is_update {
                    edda::plugin_host::update_local_plugin(&source, &target_dir)
                } else {
                    edda::plugin_host::install_local_plugin(&source, &target_dir)
                };
                if res.is_ok() {
                    edda::plugin_host::global_plugin_host().reload(host_cfg);
                }
                res
            })
            .await;
        let _ = this.update(cx, |app, cx| {
            let en = app.language() == Language::En;
            let (msg, is_err) = match outcome {
                Ok(v) => (
                    if is_update {
                        if en {
                            format!("Updated {} v{}", v.manifest.name, v.manifest.version)
                        } else {
                            format!("Actualizado {} v{}", v.manifest.name, v.manifest.version)
                        }
                    } else if en {
                        format!(
                            "Installed {} v{} (review and approve permissions below)",
                            v.manifest.name, v.manifest.version
                        )
                    } else {
                        format!(
                            "Instalado {} v{} (revisa y aprueba permisos abajo)",
                            v.manifest.name, v.manifest.version
                        )
                    },
                    false,
                ),
                Err(err) => (err.to_string(), true),
            };
            if let Some(st) = app.settings_overlay.as_mut() {
                st.plugins_ui.op_in_flight = false;
                st.plugins_ui.status_banner = Some((msg.clone(), is_err));
                if !is_err {
                    st.plugins_ui.path_input.clear();
                }
            }
            app.show_toast(msg, cx);
            cx.notify();
        });
    })
    .detach();
}
